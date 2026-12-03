"""Score a PCAP / CSV / JSONL source window by window and log alerts."""
from __future__ import annotations

import argparse
import time

from .detector import HybridDetector
from .flow_extractor import DEFAULT_WINDOW, extract_flow_features, read_packets, stream_windows
from .mitigator import AlertStorageError, ThreatLogger


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("--model", default="models/detector.joblib")
    parser.add_argument("--replay", action="store_true",
                        help="wait one window between results to imitate live traffic")
    args = parser.parse_args()

    detector = HybridDetector.load(args.model)
    logger = ThreatLogger(threshold=detector.threshold)
    # The window length must match the one used for training.
    for part in stream_windows(read_packets(args.input), DEFAULT_WINDOW):
        began = time.perf_counter()
        results = detector.detect_zero_day_anomaly(extract_flow_features(part, DEFAULT_WINDOW))
        try:
            alerts = logger.log_threat_and_mitigate(results)
        except AlertStorageError as error:
            alerts = []
            print(f"  warning: alerts for this window were not saved: {error}")
        elapsed = (time.perf_counter() - began) * 1000
        counts = results["verdict"].value_counts().to_dict()
        print(f"window {results['window_start'].iloc[0]:.0f} | packets {len(part):6,} | "
              f"flows {len(results):4} | {counts} | new alerts {len(alerts)} | {elapsed:.0f} ms")
        failed = sum(a["action_status"] == "failed" for a in alerts)
        if failed:
            print(f"  warning: {failed} webhook calls failed")
        if args.replay:
            time.sleep(max(0.0, DEFAULT_WINDOW - elapsed / 1000))


if __name__ == "__main__":
    main()
