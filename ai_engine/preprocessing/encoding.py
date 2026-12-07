"""Label and categorical encoding utilities (fitted strictly on training splits)."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional

import numpy as np

# Canonical attack family normalization across CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15, NSL-KDD
ATTACK_CATEGORY_MAP: Dict[str, str] = {
    "BENIGN": "Benign",
    "Normal": "Benign",
    "normal": "Benign",
    "DDoS": "DDoS",
    "DDOS attack-HOIC": "DDoS",
    "DDOS attack-LOIC-UDP": "DDoS",
    "DDoS attacks-LOIC-HTTP": "DDoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DoS attacks-Hulk": "DoS",
    "DoS attacks-SlowHTTPTest": "DoS",
    "DoS attacks-GoldenEye": "DoS",
    "DoS attacks-Slowloris": "DoS",
    "DoS": "DoS",
    "PortScan": "PortScan",
    "Probe": "PortScan",
    "Reconnaissance": "PortScan",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "FTP-BruteForce": "BruteForce",
    "SSH-Bruteforce": "BruteForce",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Brute Force -Web": "WebAttack",
    "Brute Force -XSS": "WebAttack",
    "SQL Injection": "WebAttack",
    "Bot": "Botnet",
    "Infiltration": "Infiltration",
    "Infilteration": "Infiltration",
    "Heartbleed": "Exploit",
    "Exploits": "Exploit",
    "Backdoor": "Backdoor",
    "Backdoors": "Backdoor",
    "Fuzzers": "Fuzzers",
    "Analysis": "Analysis",
    "Generic": "Generic",
    "Shellcode": "Exploit",
    "Worms": "Worm",
    "R2L": "R2L",
    "U2R": "U2R",
}


def map_attack_family(raw_label: str) -> str:
    """Map dataset-specific raw label to standardized attack family without discarding classes."""
    cleaned = raw_label.strip()
    if cleaned in ATTACK_CATEGORY_MAP:
        return ATTACK_CATEGORY_MAP[cleaned]
    lower = cleaned.lower()
    if lower in {"benign", "normal"}:
        return "Benign"
    if "ddos" in lower:
        return "DDoS"
    if "dos" in lower:
        return "DoS"
    if "portscan" in lower or "scan" in lower or "probe" in lower or "recon" in lower:
        return "PortScan"
    if "web attack" in lower or "xss" in lower or "sql" in lower:
        return "WebAttack"
    if "patator" in lower or "brute" in lower:
        return "BruteForce"
    if "bot" in lower:
        return "Botnet"
    if "infilt" in lower:
        return "Infiltration"
    return cleaned


class AttackLabelEncoder:
    """Maps string attack labels to contiguous integer IDs and binary flags."""

    def __init__(self, benign_labels: Optional[Iterable[str]] = None) -> None:
        self.benign_labels = {lbl.lower() for lbl in (benign_labels or ["BENIGN", "Benign", "Normal", "normal"])}
        self.classes_: List[str] = []
        self.class_to_idx_: Dict[str, int] = {}

    def fit(self, labels: Iterable[str]) -> "AttackLabelEncoder":
        unique_labels = sorted({str(lbl).strip() for lbl in labels})
        # Ensure Benign/BENIGN is index 0 when present for clarity
        benign_present = [lbl for lbl in unique_labels if lbl.lower() in self.benign_labels]
        attack_present = [lbl for lbl in unique_labels if lbl.lower() not in self.benign_labels]
        self.classes_ = benign_present + attack_present
        self.class_to_idx_ = {lbl: idx for idx, lbl in enumerate(self.classes_)}
        return self

    def transform(self, labels: Iterable[str]) -> np.ndarray:
        if not self.class_to_idx_:
            raise RuntimeError("AttackLabelEncoder must be fitted before transform().")
        return np.array(
            [self.class_to_idx_.get(str(lbl).strip(), -1) for lbl in labels],
            dtype=np.int64,
        )

    def transform_binary(self, labels: Iterable[str]) -> np.ndarray:
        """Return 0 for benign, 1 for any attack label."""
        return np.array(
            [0 if str(lbl).strip().lower() in self.benign_labels else 1 for lbl in labels],
            dtype=np.int64,
        )

    def inverse_transform(self, indices: Iterable[int]) -> List[str]:
        return [self.classes_[int(i)] if 0 <= int(i) < len(self.classes_) else "UNKNOWN" for i in indices]
