"""Synthetic labelled packet METADATA for development and testing.

Nothing is ever sent over a network: this only builds table rows.
These profiles are simplifications, so results on them say nothing
about accuracy on real traffic.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

from .flow_extractor import DEFAULT_WINDOW

ATTACKS = ["syn_flood", "udp_flood", "http_flood"]


def _flow(rng, start, window, src, dst, dport, protocol, n, label,
          flags, length, entropy, regular=None):
    if regular is None:  # irregular, bursty arrival times
        times = np.sort(rng.uniform(0, window, n))
    else:  # near-periodic arrivals; `regular` is the relative noise
        step = window / n
        times = np.arange(n) * step + rng.normal(0, regular * step, n)
        times = np.sort(np.clip(times, 0, window - 1e-3))
    return pd.DataFrame({
        "timestamp": start + np.minimum(times, window - 1e-3),
        "src_ip": src, "dst_ip": dst,
        # Floods change source port per packet; other clients reuse a few connections.
        "src_port": (rng.integers(1024, 65535, n) if label in ("syn_flood", "udp_flood")
                     else rng.choice(rng.integers(1024, 65535, rng.integers(1, 5)), n)),
        "dst_port": dport, "protocol": protocol,
        "length": np.clip(length, 40, 1514).astype(int),
        "tcp_flags": flags, "payload_entropy": np.clip(entropy, 0, 8),
        "label": label,
    })


def _benign(rng, start, window, dst):
    src = f"10.{rng.integers(0, 200)}.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
    kind = rng.choice(["web", "download", "dns", "poll"], p=[0.55, 0.15, 0.15, 0.15])
    if kind == "dns":
        n = int(rng.integers(1, 6))
        return _flow(rng, start, window, src, dst, 53, "UDP", n, "benign", "",
                     rng.normal(110, 30, n), rng.normal(4.2, 0.5, n))
    if kind == "download":
        n = int(rng.integers(100, 700))
        flags = rng.choice(["A", "PA"], n, p=[0.8, 0.2])
        return _flow(rng, start, window, src, dst, 443, "TCP", n, "benign", flags,
                     rng.choice([66, 1514], n, p=[0.7, 0.3]), rng.normal(2.5, 2.0, n))
    n = int(rng.integers(3, 15) if kind == "poll" else rng.integers(4, 90))
    flags = rng.choice(["A", "PA", "FA"], n, p=[0.55, 0.38, 0.07]).astype(object)
    flags[0] = "S"
    if rng.random() < 0.05:
        flags[-1] = "R"
    return _flow(rng, start, window, src, dst, 443, "TCP", n, "benign", flags,
                 rng.lognormal(5.8, 0.8, n), rng.normal(5.5, 1.5, n),
                 regular=0.05 if kind == "poll" else None)


def _attack(rng, start, window, dst, kind, src):
    if kind == "syn_flood":
        n = int(rng.integers(25, 500))
        flags = rng.choice(["S", "A"], n, p=[0.97, 0.03])
        return _flow(rng, start, window, src, dst, 443, "TCP", n, kind, flags,
                     rng.normal(62, 4, n), np.zeros(n))
    if kind == "udp_flood":
        n = int(rng.integers(40, 600))
        size = rng.integers(200, 1400)
        return _flow(rng, start, window, src, dst, int(rng.choice([53, 123, 443])), "UDP",
                     n, kind, "", rng.normal(size, 15, n), rng.normal(7.4, 0.3, n))
    n = int(rng.integers(20, 160))  # HTTP bots: repetitive, machine-timed requests
    flags = rng.choice(["A", "PA"], n, p=[0.35, 0.65]).astype(object)
    flags[0] = "S"
    return _flow(rng, start, window, src, dst, 443, "TCP", n, kind, flags,
                 rng.normal(340, 25, n), rng.normal(4.6, 0.25, n), regular=0.12)


def generate_traffic(seed: int = 0, windows: int = 90, window: float = DEFAULT_WINDOW,
                     start: float = 1_700_000_000.0) -> pd.DataFrame:
    """Benign background traffic, with an attack in about 60% of windows."""
    rng = np.random.default_rng(seed)
    start = np.floor(start / window) * window
    parts = []
    for i in range(windows):
        t = start + i * window
        for _ in range(int(rng.integers(20, 45))):
            dst = f"192.0.2.{rng.integers(1, 6)}"
            parts.append(_benign(rng, t, window, dst))
        if rng.random() < 0.6:
            kind = ATTACKS[int(rng.integers(len(ATTACKS)))]
            victim = f"192.0.2.{rng.integers(1, 6)}"
            for _ in range(int(rng.integers(8, 30))):
                src = f"198.51.{rng.integers(0, 255)}.{rng.integers(1, 255)}"
                parts.append(_attack(rng, t, window, victim, kind, src))
    return pd.concat(parts, ignore_index=True).sort_values("timestamp", ignore_index=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Write synthetic packet metadata to CSV.")
    parser.add_argument("--out", default="data/demo_packets.csv")
    parser.add_argument("--windows", type=int, default=12)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df = generate_traffic(args.seed, args.windows)
    df.to_csv(args.out, index=False)
    print(f"Wrote {len(df):,} synthetic packet records to {args.out}")


if __name__ == "__main__":
    main()
