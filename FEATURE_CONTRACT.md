# SentinelX 77-Feature Flow Extraction Contract

This document specifies the exact mathematical definition, data type, units, directionality, missing-value handling, zero-denominator handling, and expected range for all **77** features emitted by `network_monitor/flow_extractor.py` (`CIC_FLOW_FEATURES`).

All features are emitted as Python `float` (`float32`/`float64` compatible) with `0.0` fallback for empty sample lists and `max(1.0, (last_ts - start_ts) * 1e6)` microseconds floor for flow duration so rate divisions never produce `NaN` or `Inf`.

| # | Feature Name | Mathematical Definition | Type | Units | Direction | Missing Handling | Zero-Denom Handling | Expected Range |
|---:|---|---|---|---|---|---|---|---|
| 1 | `Destination Port` | `float(flow.dst_port)` | float | port | Bidirectional | `0.0` | N/A | `[0, 65535]` |
| 2 | `Flow Duration` | `max(1.0, (t_last - t_first) * 1e6)` | float | µs | Bidirectional | `1.0` | Clamped `>= 1.0` µs | `[1, ∞)` |
| 3 | `Total Fwd Packets` | `len(fwd_packets)` | float | count | Forward | `0.0` | N/A | `[1, ∞)` |
| 4 | `Total Backward Packets` | `len(bwd_packets)` | float | count | Backward | `0.0` | N/A | `[0, ∞)` |
| 5 | `Total Length of Fwd Packets` | `sum(fwd_payload_len)` | float | bytes | Forward | `0.0` | N/A | `[0, ∞)` |
| 6 | `Total Length of Bwd Packets` | `sum(bwd_payload_len)` | float | bytes | Backward | `0.0` | N/A | `[0, ∞)` |
| 7 | `Fwd Packet Length Max` | `max(fwd_payload_len)` | float | bytes | Forward | `0.0` | N/A | `[0, 65535]` |
| 8 | `Fwd Packet Length Min` | `min(fwd_payload_len)` | float | bytes | Forward | `0.0` | N/A | `[0, 65535]` |
| 9 | `Fwd Packet Length Mean` | `mean(fwd_payload_len)` | float | bytes | Forward | `0.0` | `0.0` if empty | `[0, 65535]` |
| 10 | `Fwd Packet Length Std` | `std(fwd_payload_len, ddof=1)` | float | bytes | Forward | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 11 | `Bwd Packet Length Max` | `max(bwd_payload_len)` | float | bytes | Backward | `0.0` | N/A | `[0, 65535]` |
| 12 | `Bwd Packet Length Min` | `min(bwd_payload_len)` | float | bytes | Backward | `0.0` | N/A | `[0, 65535]` |
| 13 | `Bwd Packet Length Mean` | `mean(bwd_payload_len)` | float | bytes | Backward | `0.0` | `0.0` if empty | `[0, 65535]` |
| 14 | `Bwd Packet Length Std` | `std(bwd_payload_len, ddof=1)` | float | bytes | Backward | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 15 | `Flow Bytes/s` | `(fwd_bytes + bwd_bytes) / (duration_us / 1e6)` | float | bytes/s | Bidirectional | `0.0` | `duration_s >= 1e-6` | `[0, ∞)` |
| 16 | `Flow Packets/s` | `(fwd_cnt + bwd_cnt) / (duration_us / 1e6)` | float | pkts/s | Bidirectional | `0.0` | `duration_s >= 1e-6` | `[0, ∞)` |
| 17 | `Flow IAT Mean` | `mean(diff(sort(all_ts)) * 1e6)` | float | µs | Bidirectional | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 18 | `Flow IAT Std` | `std(diff(sort(all_ts)) * 1e6, ddof=1)` | float | µs | Bidirectional | `0.0` | `0.0` if `n < 3` | `[0, ∞)` |
| 19 | `Flow IAT Max` | `max(diff(sort(all_ts)) * 1e6)` | float | µs | Bidirectional | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 20 | `Flow IAT Min` | `min(diff(sort(all_ts)) * 1e6)` | float | µs | Bidirectional | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 21 | `Fwd IAT Total` | `sum(diff(sort(fwd_ts)) * 1e6)` | float | µs | Forward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 22 | `Fwd IAT Mean` | `mean(diff(sort(fwd_ts)) * 1e6)` | float | µs | Forward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 23 | `Fwd IAT Std` | `std(diff(sort(fwd_ts)) * 1e6, ddof=1)` | float | µs | Forward | `0.0` | `0.0` if `n < 3` | `[0, ∞)` |
| 24 | `Fwd IAT Max` | `max(diff(sort(fwd_ts)) * 1e6)` | float | µs | Forward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 25 | `Fwd IAT Min` | `min(diff(sort(fwd_ts)) * 1e6)` | float | µs | Forward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 26 | `Bwd IAT Total` | `sum(diff(sort(bwd_ts)) * 1e6)` | float | µs | Backward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 27 | `Bwd IAT Mean` | `mean(diff(sort(bwd_ts)) * 1e6)` | float | µs | Backward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 28 | `Bwd IAT Std` | `std(diff(sort(bwd_ts)) * 1e6, ddof=1)` | float | µs | Backward | `0.0` | `0.0` if `n < 3` | `[0, ∞)` |
| 29 | `Bwd IAT Max` | `max(diff(sort(bwd_ts)) * 1e6)` | float | µs | Backward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 30 | `Bwd IAT Min` | `min(diff(sort(bwd_ts)) * 1e6)` | float | µs | Backward | `0.0` | `0.0` if `n < 2` | `[0, ∞)` |
| 31 | `Fwd PSH Flags` | `sum(fwd_tcp_psh)` | float | count | Forward | `0.0` | N/A | `[0, ∞)` |
| 32 | `Bwd PSH Flags` | `sum(bwd_tcp_psh)` | float | count | Backward | `0.0` | N/A | `[0, ∞)` |
| 33 | `Fwd URG Flags` | `sum(fwd_tcp_urg)` | float | count | Forward | `0.0` | N/A | `[0, ∞)` |
| 34 | `Bwd URG Flags` | `sum(bwd_tcp_urg)` | float | count | Backward | `0.0` | N/A | `[0, ∞)` |
| 35 | `Fwd Header Length` | `sum(fwd_ip_hdr + fwd_trans_hdr)` | float | bytes | Forward | `0.0` | N/A | `[0, ∞)` |
| 36 | `Bwd Header Length` | `sum(bwd_ip_hdr + bwd_trans_hdr)` | float | bytes | Backward | `0.0` | N/A | `[0, ∞)` |
| 37 | `Fwd Packets/s` | `fwd_cnt / (duration_us / 1e6)` | float | pkts/s | Forward | `0.0` | `duration_s >= 1e-6` | `[0, ∞)` |
| 38 | `Bwd Packets/s` | `bwd_cnt / (duration_us / 1e6)` | float | pkts/s | Backward | `0.0` | `duration_s >= 1e-6` | `[0, ∞)` |
| 39 | `Min Packet Length` | `min(all_payload_len)` | float | bytes | Bidirectional | `0.0` | N/A | `[0, 65535]` |
| 40 | `Max Packet Length` | `max(all_payload_len)` | float | bytes | Bidirectional | `0.0` | N/A | `[0, 65535]` |
| 41 | `Packet Length Mean` | `mean(all_payload_len)` | float | bytes | Bidirectional | `0.0` | `0.0` if empty | `[0, 65535]` |
| 42 | `Packet Length Std` | `std(all_payload_len, ddof=1)` | float | bytes | Bidirectional | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 43 | `Packet Length Variance` | `Packet Length Std ** 2` | float | bytes² | Bidirectional | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 44 | `FIN Flag Count` | `sum(all_tcp_fin)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 45 | `SYN Flag Count` | `sum(all_tcp_syn)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 46 | `RST Flag Count` | `sum(all_tcp_rst)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 47 | `PSH Flag Count` | `sum(all_tcp_psh)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 48 | `ACK Flag Count` | `sum(all_tcp_ack)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 49 | `URG Flag Count` | `sum(all_tcp_urg)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 50 | `CWE Flag Count` | `sum(all_tcp_cwe)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 51 | `ECE Flag Count` | `sum(all_tcp_ece)` | float | count | Bidirectional | `0.0` | N/A | `[0, ∞)` |
| 52 | `Down/Up Ratio` | `bwd_cnt / fwd_cnt` | float | ratio | Bidirectional | `0.0` | `0.0` if `fwd_cnt == 0` | `[0, ∞)` |
| 53 | `Average Packet Size` | `total_bytes / total_cnt` | float | bytes | Bidirectional | `0.0` | `max(1, total_cnt)` | `[0, 65535]` |
| 54 | `Avg Fwd Segment Size` | `Fwd Packet Length Mean` | float | bytes | Forward | `0.0` | `0.0` if empty | `[0, 65535]` |
| 55 | `Avg Bwd Segment Size` | `Bwd Packet Length Mean` | float | bytes | Backward | `0.0` | `0.0` if empty | `[0, 65535]` |
| 56 | `Fwd Avg Bytes/Bulk` | Bulk transfer bytes/bulk (0 when unbatched) | float | bytes/bulk | Forward | `0.0` | `0.0` | `[0, ∞)` |
| 57 | `Fwd Avg Packets/Bulk` | Bulk transfer pkts/bulk (0 when unbatched) | float | pkts/bulk | Forward | `0.0` | `0.0` | `[0, ∞)` |
| 58 | `Fwd Avg Bulk Rate` | Bulk transfer rate (0 when unbatched) | float | bytes/s | Forward | `0.0` | `0.0` | `[0, ∞)` |
| 59 | `Bwd Avg Bytes/Bulk` | Bulk transfer bytes/bulk (0 when unbatched) | float | bytes/bulk | Backward | `0.0` | `0.0` | `[0, ∞)` |
| 60 | `Bwd Avg Packets/Bulk` | Bulk transfer pkts/bulk (0 when unbatched) | float | pkts/bulk | Backward | `0.0` | `0.0` | `[0, ∞)` |
| 61 | `Bwd Avg Bulk Rate` | Bulk transfer rate (0 when unbatched) | float | bytes/s | Backward | `0.0` | `0.0` | `[0, ∞)` |
| 62 | `Subflow Fwd Packets` | `Total Fwd Packets` (single subflow) | float | count | Forward | `0.0` | N/A | `[1, ∞)` |
| 63 | `Subflow Fwd Bytes` | `Total Length of Fwd Packets` | float | bytes | Forward | `0.0` | N/A | `[0, ∞)` |
| 64 | `Subflow Bwd Packets` | `Total Backward Packets` | float | count | Backward | `0.0` | N/A | `[0, ∞)` |
| 65 | `Subflow Bwd Bytes` | `Total Length of Bwd Packets` | float | bytes | Backward | `0.0` | N/A | `[0, ∞)` |
| 66 | `Init_Win_bytes_forward` | First non-zero forward TCP window (`-1` if absent) | float | bytes | Forward | `-1.0` | N/A | `[-1, 65535]` |
| 67 | `Init_Win_bytes_backward` | First non-zero backward TCP window (`-1` if absent) | float | bytes | Backward | `-1.0` | N/A | `[-1, 65535]` |
| 68 | `act_data_pkt_fwd` | Count of forward packets with `payload_len > 0` | float | count | Forward | `0.0` | N/A | `[0, ∞)` |
| 69 | `min_seg_size_forward` | Minimum forward header length observed | float | bytes | Forward | `0.0` | N/A | `[0, ∞)` |
| 70 | `Active Mean` | `mean(active_burst_durations_us)` | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
| 71 | `Active Std` | `std(active_burst_durations_us, ddof=1)` | float | µs | Bidirectional | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 72 | `Active Max` | `max(active_burst_durations_us)` | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
| 73 | `Active Min` | `min(active_burst_durations_us)` | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
| 74 | `Idle Mean` | `mean(idle_gap_durations_us)` (`gap > idle_split_sec`) | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
| 75 | `Idle Std` | `std(idle_gap_durations_us, ddof=1)` | float | µs | Bidirectional | `0.0` | `0.0` if `n <= 1` | `[0, ∞)` |
| 76 | `Idle Max` | `max(idle_gap_durations_us)` | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
| 77 | `Idle Min` | `min(idle_gap_durations_us)` | float | µs | Bidirectional | `0.0` | `0.0` if no idle split | `[0, ∞)` |
