"""Post one window of demo packets to the local API."""
from __future__ import annotations

import numpy as np
import pandas as pd
import requests

from .flow_extractor import DEFAULT_WINDOW, PACKET_COLUMNS


def main() -> None:
    df = pd.read_csv("data/demo_packets.csv").fillna({"tcp_flags": ""})
    window = np.floor(df["timestamp"] / DEFAULT_WINDOW)
    # Pick the first window that contains attack traffic.
    chosen = window[df["label"] != "benign"].iloc[0]
    packets = df.loc[window == chosen, PACKET_COLUMNS].to_dict("records")
    response = requests.post("http://127.0.0.1:8000/score", json={"packets": packets}, timeout=30)
    response.raise_for_status()
    body = response.json()
    print(f"Sent {len(packets):,} packets | flows {len(body['flows'])} | "
          f"new alerts {len(body['new_alerts'])}")
    for alert in body["new_alerts"][:5]:
        print(alert["src_ip"], alert["attack_type"], alert["action"], alert["action_status"])


if __name__ == "__main__":
    main()
