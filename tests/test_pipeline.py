import pandas as pd
import pytest

from src.detector import HybridDetector
from src.flow_extractor import (FEATURE_COLUMNS, PACKET_COLUMNS, byte_entropy,
                                extract_flow_features, read_packets, stream_windows)
from src.mitigator import ThreatLogger
from src.synthetic import generate_traffic


def packets(times, flags="S"):
    return pd.DataFrame([(t, "198.51.100.1", "192.0.2.1", 1234, 443, "TCP", 60, flags, 0.0)
                         for t in times], columns=PACKET_COLUMNS)


@pytest.fixture(scope="module")
def detector():
    return HybridDetector().fit(extract_flow_features(generate_traffic(seed=1, windows=40)))


def test_byte_entropy():
    assert byte_entropy(b"") == 0
    assert byte_entropy(b"aaaa") == 0
    assert byte_entropy(bytes(range(256))) == pytest.approx(8)


def test_flow_features_by_hand():
    row = extract_flow_features(packets([10.0, 11.0, 12.0, 13.0])).iloc[0]
    assert row["pps"] == pytest.approx(0.8)
    assert row["syn_ratio"] == 1
    assert row["syn_ack_ratio"] == 4
    assert row["iat_mean"] == pytest.approx(1)
    assert row["iat_var"] == pytest.approx(0)
    assert row["duration"] == pytest.approx(3)


def test_single_packet_has_finite_features():
    flows = extract_flow_features(packets([10.0]))
    assert flows[FEATURE_COLUMNS].notna().all().all()


def test_stream_windows_across_chunks():
    data = packets([1, 2, 6, 7, 11])
    parts = list(stream_windows([data.iloc[:1], data.iloc[1:3], data.iloc[3:]]))
    assert [len(p) for p in parts] == [2, 2, 1]


def test_pcap_reader(tmp_path):
    from scapy.all import IP, TCP, Ether, Raw, wrpcap

    pkt = Ether() / IP(src="198.51.100.1", dst="192.0.2.1") / TCP(dport=80, flags="PA") / Raw(b"aaaa")
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [pkt])  # writes a file only; nothing is transmitted
    row = next(read_packets(str(path))).iloc[0]
    assert (row["dst_port"], row["tcp_flags"], row["payload_entropy"]) == (80, "PA", 0)


def test_detector_finds_known_attacks(detector):
    results = detector.detect_zero_day_anomaly(extract_flow_features(generate_traffic(seed=5, windows=20)))
    attacks = results[results["label"] != "benign"]
    assert (attacks["verdict"] != "benign").mean() > 0.9


def alert_frame(src, verdict="known_attack", kind="http_flood"):
    return pd.DataFrame([{"window_start": 10.0, "src_ip": src, "dst_ip": "192.0.2.1",
                          "dst_port": 443, "protocol": "TCP", "verdict": verdict,
                          "attack_type": kind, "attack_probability": 0.97, "anomaly_score": 0.6}])


def test_logger_deduplicates_across_restarts(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("WEBHOOK_URL", raising=False)
    path = str(tmp_path / "alerts.jsonl")
    first = ThreatLogger(fallback_path=path).log_threat_and_mitigate(alert_frame("198.51.100.1"))
    assert first[0]["action"] == "block"
    assert ThreatLogger(fallback_path=path).log_threat_and_mitigate(alert_frame("198.51.100.1")) == []


def test_allowlist_and_unknown_are_never_blocked(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    logger = ThreatLogger(fallback_path=str(tmp_path / "a.jsonl"), allowlist="10.0.0.0/8")
    assert logger.log_threat_and_mitigate(alert_frame("10.1.1.1"))[0]["action"] == "review"
    unknown = alert_frame("198.51.100.9", "unknown_anomaly", "unknown")
    assert logger.log_threat_and_mitigate(unknown)[0]["action"] == "review"
