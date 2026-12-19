"""Independent PCAP-based numerical validation of all 77 CICFlowMeter-compatible features."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from scapy.all import IP, Raw, TCP, UDP, rdpcap, wrpcap

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from network_monitor.flow_extractor import FlowExtractor
from network_monitor.packet_capture import parse_scapy_packet


def _independent_reference_tcp_features(pkts) -> dict[str, float]:
    """Independent reference implementation directly from raw Scapy PCAP packets."""
    ts_all = [float(p.time) for p in pkts]
    t0, t1 = min(ts_all), max(ts_all)
    dur_us = max(1.0, (t1 - t0) * 1_000_000.0)
    dur_s = dur_us / 1_000_000.0

    src0, sport0 = str(pkts[0][IP].src), int(pkts[0][TCP].sport)
    fwd_pkts = [p for p in pkts if str(p[IP].src) == src0 and int(p[TCP].sport) == sport0]
    bwd_pkts = [p for p in pkts if not (str(p[IP].src) == src0 and int(p[TCP].sport) == sport0)]

    fwd_lens = [float(len(p[TCP].payload)) for p in fwd_pkts]
    bwd_lens = [float(len(p[TCP].payload)) for p in bwd_pkts]
    all_lens = [float(len(p[TCP].payload)) for p in pkts]

    def stats(vals: list[float]):
        if not vals:
            return 0.0, 0.0, 0.0, 0.0
        a = np.asarray(vals, dtype=np.float64)
        return float(np.max(a)), float(np.min(a)), float(np.mean(a)), float(np.std(a, ddof=1) if len(a) > 1 else 0.0)

    def iats(ts_list: list[float]):
        if len(ts_list) < 2:
            return []
        return (np.diff(np.sort(np.asarray(ts_list, dtype=np.float64))) * 1_000_000.0).tolist()

    f_max, f_min, f_mean, f_std = stats(fwd_lens)
    b_max, b_min, b_mean, b_std = stats(bwd_lens)
    a_max, a_min, a_mean, a_std = stats(all_lens)

    all_iats = iats(ts_all)
    fwd_iats = iats([float(p.time) for p in fwd_pkts])
    bwd_iats = iats([float(p.time) for p in bwd_pkts])
    ai_max, ai_min, ai_mean, ai_std = stats(all_iats)
    fi_max, fi_min, fi_mean, fi_std = stats(fwd_iats)
    bi_max, bi_min, bi_mean, bi_std = stats(bwd_iats)

    def hdr_len(p):
        return int(p[IP].ihl) * 4 + int(p[TCP].dataofs) * 4

    flags_count = {f: sum(int(f in str(p[TCP].flags)) for p in pkts) for f in ("F", "S", "R", "P", "A", "U", "C", "E")}
    fwd_bytes = float(sum(fwd_lens))
    bwd_bytes = float(sum(bwd_lens))
    tot_bytes = fwd_bytes + bwd_bytes
    tot_cnt = len(pkts)

    return {
        "Destination Port": float(pkts[0][TCP].dport),
        "Flow Duration": dur_us,
        "Total Fwd Packets": float(len(fwd_pkts)),
        "Total Backward Packets": float(len(bwd_pkts)),
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Fwd Packet Length Max": f_max,
        "Fwd Packet Length Min": f_min,
        "Fwd Packet Length Mean": f_mean,
        "Fwd Packet Length Std": f_std,
        "Bwd Packet Length Max": b_max,
        "Bwd Packet Length Min": b_min,
        "Bwd Packet Length Mean": b_mean,
        "Bwd Packet Length Std": b_std,
        "Flow Bytes/s": tot_bytes / dur_s,
        "Flow Packets/s": tot_cnt / dur_s,
        "Flow IAT Mean": ai_mean,
        "Flow IAT Std": ai_std,
        "Flow IAT Max": ai_max,
        "Flow IAT Min": ai_min,
        "Fwd IAT Total": float(sum(fwd_iats)),
        "Fwd IAT Mean": fi_mean,
        "Fwd IAT Std": fi_std,
        "Fwd IAT Max": fi_max,
        "Fwd IAT Min": fi_min,
        "Bwd IAT Total": float(sum(bwd_iats)),
        "Bwd IAT Mean": bi_mean,
        "Bwd IAT Std": bi_std,
        "Bwd IAT Max": bi_max,
        "Bwd IAT Min": bi_min,
        "Fwd PSH Flags": float(sum(int("P" in str(p[TCP].flags)) for p in fwd_pkts)),
        "Bwd PSH Flags": float(sum(int("P" in str(p[TCP].flags)) for p in bwd_pkts)),
        "Fwd URG Flags": float(sum(int("U" in str(p[TCP].flags)) for p in fwd_pkts)),
        "Bwd URG Flags": float(sum(int("U" in str(p[TCP].flags)) for p in bwd_pkts)),
        "Fwd Header Length": float(sum(hdr_len(p) for p in fwd_pkts)),
        "Bwd Header Length": float(sum(hdr_len(p) for p in bwd_pkts)),
        "Fwd Packets/s": len(fwd_pkts) / dur_s,
        "Bwd Packets/s": len(bwd_pkts) / dur_s,
        "Min Packet Length": a_min,
        "Max Packet Length": a_max,
        "Packet Length Mean": a_mean,
        "Packet Length Std": a_std,
        "Packet Length Variance": a_std ** 2,
        "FIN Flag Count": float(flags_count["F"]),
        "SYN Flag Count": float(flags_count["S"]),
        "RST Flag Count": float(flags_count["R"]),
        "PSH Flag Count": float(flags_count["P"]),
        "ACK Flag Count": float(flags_count["A"]),
        "URG Flag Count": float(flags_count["U"]),
        "CWE Flag Count": float(flags_count["C"]),
        "ECE Flag Count": float(flags_count["E"]),
        "Down/Up Ratio": float(len(bwd_pkts) / len(fwd_pkts)),
        "Average Packet Size": tot_bytes / tot_cnt,
        "Avg Fwd Segment Size": f_mean,
        "Avg Bwd Segment Size": b_mean,
        "Fwd Avg Bytes/Bulk": 0.0,
        "Fwd Avg Packets/Bulk": 0.0,
        "Fwd Avg Bulk Rate": 0.0,
        "Bwd Avg Bytes/Bulk": 0.0,
        "Bwd Avg Packets/Bulk": 0.0,
        "Bwd Avg Bulk Rate": 0.0,
        "Subflow Fwd Packets": float(len(fwd_pkts)),
        "Subflow Fwd Bytes": fwd_bytes,
        "Subflow Bwd Packets": float(len(bwd_pkts)),
        "Subflow Bwd Bytes": bwd_bytes,
        "Init_Win_bytes_forward": float(fwd_pkts[0][TCP].window),
        "Init_Win_bytes_backward": float(bwd_pkts[0][TCP].window),
        "act_data_pkt_fwd": float(sum(1 for l in fwd_lens if l > 0)),
        "min_seg_size_forward": float(min(hdr_len(p) for p in fwd_pkts)),
        "Active Mean": 0.0,
        "Active Std": 0.0,
        "Active Max": 0.0,
        "Active Min": 0.0,
        "Idle Mean": 0.0,
        "Idle Std": 0.0,
        "Idle Max": 0.0,
        "Idle Min": 0.0,
    }


def test_pcap_77_features_match_independent_reference(tmp_path: Path):
    pcap_path = tmp_path / "validation_sample.pcap"
    t0 = 1_700_000_000.0
    raw_pkts = [
        IP(src="10.0.1.5", dst="10.0.2.10") / TCP(sport=51000, dport=443, flags="S", seq=100, window=64240),
        IP(src="10.0.2.10", dst="10.0.1.5") / TCP(sport=443, dport=51000, flags="SA", seq=200, window=65160),
        IP(src="10.0.1.5", dst="10.0.2.10") / TCP(sport=51000, dport=443, flags="PA", seq=101, window=64240) / Raw(b"A" * 120),
        IP(src="10.0.2.10", dst="10.0.1.5") / TCP(sport=443, dport=51000, flags="PA", seq=201, window=65160) / Raw(b"B" * 340),
        IP(src="10.0.1.5", dst="10.0.2.10") / TCP(sport=51000, dport=443, flags="PA", seq=221, window=64240) / Raw(b"C" * 80),
        IP(src="10.0.1.5", dst="10.0.2.10") / TCP(sport=51000, dport=443, flags="FA", seq=301, window=64240),
    ]
    offsets = [0.0, 0.02, 0.05, 0.11, 0.16, 0.25]
    for p, off in zip(raw_pkts, offsets):
        p.time = t0 + off

    # Also include a UDP flow to verify multi-protocol PCAP handling
    udp_pkt = IP(src="10.0.1.5", dst="8.8.8.8") / UDP(sport=5353, dport=53) / Raw(b"DNSQUERY")
    udp_pkt.time = t0 + 0.30
    wrpcap(str(pcap_path), raw_pkts + [udp_pkt])

    loaded = rdpcap(str(pcap_path))
    extractor = FlowExtractor(flow_timeout_sec=120.0, idle_split_sec=5.0)
    completed = []
    for pkt in loaded:
        rec = parse_scapy_packet(pkt)
        assert rec is not None
        completed.extend(extractor.ingest_packet(rec))
    completed.extend(extractor.flush_all())

    tcp_flows = [f for f in completed if f["protocol"] == "TCP"]
    assert len(tcp_flows) == 1
    actual_feats = tcp_flows[0]["features"]
    assert list(actual_feats.keys()) == CIC_FLOW_FEATURES
    assert len(actual_feats) == 77

    expected_feats = _independent_reference_tcp_features([p for p in loaded if TCP in p])
    for feat_name in CIC_FLOW_FEATURES:
        assert actual_feats[feat_name] == pytest.approx(expected_feats[feat_name], rel=1e-5, abs=1e-5), (
            f"Mismatch on feature '{feat_name}': actual={actual_feats[feat_name]}, expected={expected_feats[feat_name]}"
        )
