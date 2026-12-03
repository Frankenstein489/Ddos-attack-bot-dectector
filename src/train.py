"""Train the hybrid detector on synthetic data or your own labelled flows."""
from __future__ import annotations

import argparse

import pandas as pd
from sklearn.metrics import classification_report

from .detector import HybridDetector
from .flow_extractor import extract_flow_features
from .synthetic import generate_traffic


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", nargs="+",
                        help="labelled CSVs made by src.flow_extractor (default: synthetic data)")
    parser.add_argument("--model", default="models/detector.joblib")
    args = parser.parse_args()

    if args.features:
        data = pd.concat([pd.read_csv(f) for f in args.features], ignore_index=True)
        # Split by time so one attack window never appears on both sides.
        # Each class is split separately because captures may cover different days.
        is_test = pd.Series(False, index=data.index)
        for _, group in data.groupby("label"):
            cut = group["window_start"].quantile(0.75)
            is_test[group.index[group["window_start"] > cut]] = True
        train, test = data[~is_test], data[is_test]
        source = "your labelled flows (latest windows of each class held out)"
    else:
        train = extract_flow_features(generate_traffic(seed=1, windows=120))
        test = extract_flow_features(generate_traffic(seed=2, windows=60))
        source = "SYNTHETIC traffic (not a measure of real-world accuracy)"
    if test.empty:
        raise SystemExit("Not enough time windows to create a test set.")

    detector = HybridDetector().fit(train)
    results = detector.detect_zero_day_anomaly(test)
    predicted = detector.classifier.predict(detector._matrix(test))

    print(f"Data: {source}")
    print(f"Train flows: {len(train):,} | Test flows: {len(test):,}\n")
    print("Supervised classifier:")
    print(classification_report(test["label"], predicted, digits=3, zero_division=0))
    print("Hybrid verdicts by true label:")
    print(pd.crosstab(results["label"], results["verdict"]).to_string())
    detector.save(args.model)
    print(f"\nModel saved to {args.model}")


if __name__ == "__main__":
    main()
