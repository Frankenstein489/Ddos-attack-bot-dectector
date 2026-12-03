"""Latency, evasion-robustness and unseen-attack benchmarks (synthetic data)."""
from __future__ import annotations

import argparse
import platform
import time

import numpy as np
import pandas as pd

from .detector import ALERT_VERDICTS, HybridDetector
from .flow_extractor import extract_flow_features
from .synthetic import ATTACKS, generate_traffic


def perturb(packets: pd.DataFrame, jitter: float = 0.0, keep: float = 1.0,
            pad: int = 0, seed: int = 0) -> pd.DataFrame:
    """Modify ATTACK rows of an offline test table to imitate evasive bots."""
    rng = np.random.default_rng(seed)
    attack = packets["label"] != "benign"
    changed = packets[attack].copy()
    if keep < 1.0:  # low-and-slow: fewer packets per window
        changed = changed[rng.random(len(changed)) < keep]
    changed["timestamp"] += rng.uniform(0, jitter, len(changed)) if jitter else 0.0
    if pad:
        changed["length"] = np.minimum(changed["length"] + rng.integers(0, pad + 1, len(changed)), 1514)
    return pd.concat([packets[~attack], changed]).sort_values("timestamp", ignore_index=True)


def rates(results: pd.DataFrame) -> dict:
    attack = results[results["label"] != "benign"]
    benign = results[results["label"] == "benign"]
    return {
        "supervised_recall": (attack["verdict"] == "known_attack").mean(),
        "anomaly_recall": attack["is_anomaly"].mean(),
        "hybrid_recall": attack["verdict"].isin(ALERT_VERDICTS).mean(),
        "hybrid_false_positive": benign["verdict"].isin(ALERT_VERDICTS).mean(),
    }


def latency(detector, packets, repeats: int) -> pd.DataFrame:
    flows = extract_flow_features(packets)
    batch = flows.head(1000)
    if len(batch) < 1000:
        raise ValueError("Need at least 1000 flows")
    keys = ["src_ip", "dst_ip", "dst_port", "protocol"]
    subset = packets.assign(window_start=np.floor(packets["timestamp"] / 5.0) * 5.0).merge(
        batch[["window_start"] + keys], on=["window_start"] + keys)
    timings = {"feature extraction": [], "inference": []}
    for _ in range(repeats):
        t0 = time.perf_counter()
        features = extract_flow_features(subset)
        t1 = time.perf_counter()
        detector.detect_zero_day_anomaly(features)
        t2 = time.perf_counter()
        timings["feature extraction"].append((t1 - t0) * 1000)
        timings["inference"].append((t2 - t1) * 1000)
    return pd.DataFrame([
        {"stage": k, "median_ms": np.median(v), "p95_ms": np.percentile(v, 95),
         "packets": len(subset)} for k, v in timings.items()])


def markdown(df: pd.DataFrame) -> str:
    def cell(v):
        return f"{v:.3f}" if isinstance(v, float) else str(v)
    lines = ["| " + " | ".join(df.columns) + " |", "|" + "---|" * len(df.columns)]
    lines += ["| " + " | ".join(cell(v) for v in row) + " |" for row in df.itertuples(index=False)]
    return "\n".join(lines)


def benchmark_robustness_and_latency(repeats: int = 30) -> str:
    train = extract_flow_features(generate_traffic(seed=1, windows=120))
    test_packets = generate_traffic(seed=2, windows=60)
    detector = HybridDetector().fit(train)

    speed = latency(detector, test_packets, repeats)

    scenarios = {
        "unmodified": {}, "jitter up to 0.1 s": {"jitter": 0.1},
        "jitter up to 2 s": {"jitter": 2.0}, "rate cut to 25%": {"keep": 0.25},
        "rate cut to 5%": {"keep": 0.05}, "random padding": {"pad": 600},
        "5% rate + jitter + padding": {"keep": 0.05, "jitter": 2.0, "pad": 600},
    }
    evasion = pd.DataFrame([
        {"scenario": name, **rates(detector.detect_zero_day_anomaly(
            extract_flow_features(perturb(test_packets, **kwargs))))}
        for name, kwargs in scenarios.items()])

    test = extract_flow_features(test_packets)
    unseen = []
    for held_out in ATTACKS:
        model = HybridDetector().fit(train[train["label"] != held_out])
        subset = test[test["label"].isin(["benign", held_out])]
        unseen.append({"unseen_attack": held_out, **rates(model.detect_zero_day_anomaly(subset))})

    return "\n\n".join([
        "# Benchmark results (synthetic traffic only)",
        f"Environment: Python {platform.python_version()}, {platform.system()} {platform.machine()}. "
        "Timings depend on the machine.",
        "## Latency per 1,000 flows", markdown(speed),
        "## Evasion (attack flows modified, model unchanged)", markdown(evasion),
        "## Unseen attack (class removed from training)", markdown(pd.DataFrame(unseen)),
    ]) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="benchmark_results.md")
    args = parser.parse_args()
    report = benchmark_robustness_and_latency()
    with open(args.out, "w") as handle:
        handle.write(report)
    print(report)


if __name__ == "__main__":
    main()
