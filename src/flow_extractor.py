"""Turn packet metadata into time-windowed behavioural flow features."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Iterable, Iterator

import numpy as np
import pandas as pd

PACKET_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "protocol", "length", "tcp_flags", "payload_entropy",
]
KEY_COLUMNS = ["window_start", "src_ip", "dst_ip", "dst_port", "protocol"]
FEATURE_COLUMNS = [
    "pps", "bytes_per_sec", "mean_pkt_len", "std_pkt_len",
    "syn_ratio", "syn_ack_ratio", "rst_ratio",
    "duration", "iat_mean", "iat_var", "iat_cv",
    "payload_entropy_mean", "payload_entropy_std",
    "unique_src_ports", "dst_unique_sources", "dst_pps",
    "is_tcp", "is_udp",
]
DEFAULT_WINDOW = 5.0


def byte_entropy(data: bytes) -> float:
    """Shannon entropy of a byte string, from 0 to 8 bits per byte."""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def extract_flow_features(packets: pd.DataFrame, window: float = DEFAULT_WINDOW) -> pd.DataFrame:
    """One row per (time window, source, destination, port, protocol).

    Rates are divided by the window length, so single-packet flows
    cannot produce enormous values. An optional ``label`` column is kept.
    """
    missing = set(PACKET_COLUMNS) - set(packets.columns)
    if missing:
        raise ValueError(f"Missing packet columns: {sorted(missing)}")
    if window <= 0:
        raise ValueError("window must be positive")
    has_label = "label" in packets.columns
    if packets.empty:
        extra = ["label"] if has_label else []
        return pd.DataFrame(columns=KEY_COLUMNS + FEATURE_COLUMNS + extra)

    df = packets.copy()
    df["tcp_flags"] = df["tcp_flags"].fillna("").astype(str).str.upper()
    df["protocol"] = df["protocol"].astype(str).str.upper()
    df["window_start"] = np.floor(df["timestamp"] / window) * window
    df = df.sort_values(KEY_COLUMNS + ["timestamp"], kind="stable")

    syn = df["tcp_flags"].str.contains("S", regex=False)
    ack = df["tcp_flags"].str.contains("A", regex=False)
    df["is_syn"] = (syn & ~ack).astype(int)
    df["is_ack"] = ack.astype(int)
    df["is_rst"] = df["tcp_flags"].str.contains("R", regex=False).astype(int)
    df["iat"] = df.groupby(KEY_COLUMNS, sort=False)["timestamp"].diff()

    flows = df.groupby(KEY_COLUMNS, sort=False).agg(
        packets=("length", "size"),
        total_bytes=("length", "sum"),
        mean_pkt_len=("length", "mean"),
        std_pkt_len=("length", "std"),
        syn=("is_syn", "sum"),
        ack=("is_ack", "sum"),
        rst=("is_rst", "sum"),
        first=("timestamp", "min"),
        last=("timestamp", "max"),
        iat_mean=("iat", "mean"),
        iat_var=("iat", "var"),
        payload_entropy_mean=("payload_entropy", "mean"),
        payload_entropy_std=("payload_entropy", "std"),
        unique_src_ports=("src_port", "nunique"),
    ).reset_index()

    flows["pps"] = flows["packets"] / window
    flows["bytes_per_sec"] = flows["total_bytes"] / window
    flows["syn_ratio"] = flows["syn"] / flows["packets"]
    flows["syn_ack_ratio"] = flows["syn"] / (flows["ack"] + 1)
    flows["rst_ratio"] = flows["rst"] / flows["packets"]
    flows["duration"] = flows["last"] - flows["first"]
    # ddof=1 is undefined for one value; treat that as "no variation".
    for col in ["std_pkt_len", "iat_mean", "iat_var", "payload_entropy_std"]:
        flows[col] = flows[col].fillna(0.0)
    flows["iat_cv"] = np.where(
        flows["iat_mean"] > 0,
        np.sqrt(flows["iat_var"]) / flows["iat_mean"].replace(0, 1), 0.0,
    )
    flows["is_tcp"] = (flows["protocol"] == "TCP").astype(int)
    flows["is_udp"] = (flows["protocol"] == "UDP").astype(int)

    # Destination-level context exposes attacks spread across many sources.
    context = df.groupby(["window_start", "dst_ip"]).agg(
        dst_unique_sources=("src_ip", "nunique"), dst_packets=("src_ip", "size"),
    ).reset_index()
    flows = flows.merge(context, on=["window_start", "dst_ip"], how="left")
    flows["dst_pps"] = flows["dst_packets"] / window

    columns = KEY_COLUMNS + FEATURE_COLUMNS
    if has_label:
        labels = df.groupby(KEY_COLUMNS, sort=False)["label"].first().reset_index()
        flows = flows.merge(labels, on=KEY_COLUMNS, how="left")
        columns = columns + ["label"]
    return flows[columns]


def stream_windows(chunks: Iterable[pd.DataFrame], window: float = DEFAULT_WINDOW) -> Iterator[pd.DataFrame]:
    """Yield the packets of each completed window from time-ordered chunks."""
    buffer = None
    for chunk in chunks:
        buffer = chunk if buffer is None else pd.concat([buffer, chunk], ignore_index=True)
        if buffer.empty:
            continue
        ids = np.floor(buffer["timestamp"] / window)
        newest = ids.max()
        for _, part in buffer[ids < newest].groupby(ids[ids < newest]):
            yield part
        buffer = buffer[ids == newest]
    if buffer is not None and not buffer.empty:
        yield buffer


def _pcap_chunks(path: str, chunksize: int) -> Iterator[pd.DataFrame]:
    from scapy.all import IP, TCP, UDP, IPv6, Padding, PcapReader

    rows = []
    with PcapReader(path) as reader:
        for pkt in reader:
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if ip is None:
                continue
            sport = dport = 0
            flags, payload, protocol = "", b"", "OTHER"
            layer = pkt.getlayer(TCP) or pkt.getlayer(UDP)
            if layer is not None:
                protocol = "TCP" if pkt.haslayer(TCP) else "UDP"
                sport, dport = int(layer.sport), int(layer.dport)
                payload = bytes(layer.payload)
                if pkt.haslayer(Padding):  # drop Ethernet padding
                    payload = payload[: len(payload) - len(bytes(pkt[Padding]))]
                if protocol == "TCP":
                    flags = str(layer.flags)
            rows.append((float(pkt.time), ip.src, ip.dst, sport, dport, protocol,
                         len(pkt), flags, byte_entropy(payload)))
            if len(rows) >= chunksize:
                yield pd.DataFrame(rows, columns=PACKET_COLUMNS)
                rows = []
    if rows:
        yield pd.DataFrame(rows, columns=PACKET_COLUMNS)


def read_packets(path: str, chunksize: int = 50_000) -> Iterator[pd.DataFrame]:
    """Stream packet records from .pcap/.pcapng, .csv or .jsonl files."""
    suffix = Path(path).suffix.lower()
    if suffix in {".pcap", ".pcapng", ".cap"}:
        yield from _pcap_chunks(path, chunksize)
    elif suffix == ".csv":
        yield from pd.read_csv(path, chunksize=chunksize)
    elif suffix in {".jsonl", ".ndjson"}:
        yield from pd.read_json(path, lines=True, chunksize=chunksize, convert_dates=False)
    else:
        raise ValueError(f"Unsupported input type: {suffix}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a flow feature CSV for training.")
    parser.add_argument("input")
    parser.add_argument("--out", required=True)
    parser.add_argument("--window", type=float, default=DEFAULT_WINDOW)
    parser.add_argument("--attacker", action="append", default=[],
                        help="attacker source IP (repeatable); other sources are labelled benign")
    parser.add_argument("--attack-label", help="label for attacker flows, e.g. http_flood")
    args = parser.parse_args()
    if bool(args.attacker) != bool(args.attack_label):
        parser.error("--attacker and --attack-label must be used together")

    first = True
    for part in stream_windows(read_packets(args.input), args.window):
        flows = extract_flow_features(part, args.window)
        if args.attacker:
            flows["label"] = np.where(flows["src_ip"].isin(args.attacker), args.attack_label, "benign")
        flows.to_csv(args.out, mode="w" if first else "a", header=first, index=False)
        first = False
    print("No IP packets found." if first else f"Features written to {args.out}")


if __name__ == "__main__":
    main()
