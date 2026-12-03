"""FastAPI endpoint for scoring batches of packet metadata."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import List

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, IPvAnyAddress

import pandas as pd

from src.detector import HybridDetector
from src.flow_extractor import PACKET_COLUMNS, extract_flow_features
from src.mitigator import AlertStorageError, ThreatLogger

state = {}


class Packet(BaseModel):
    timestamp: float = Field(ge=0, le=4102444800)
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(pattern="^(TCP|UDP|OTHER)$")
    length: int = Field(ge=1, le=65575)
    tcp_flags: str = Field(default="", max_length=10)
    payload_entropy: float = Field(ge=0, le=8)


class Batch(BaseModel):
    """Send all packets of a complete 5-second window together."""
    packets: List[Packet] = Field(min_length=1, max_length=50_000)


@asynccontextmanager
async def lifespan(app: FastAPI):
    state["detector"] = HybridDetector.load(os.getenv("MODEL_PATH", "models/detector.joblib"))
    state["logger"] = ThreatLogger(threshold=state["detector"].threshold)
    yield
    state.clear()


app = FastAPI(title="DDoS Attack Bot Detector", lifespan=lifespan)


@app.exception_handler(AlertStorageError)
async def storage_error(request, error):
    return JSONResponse(status_code=503, content={"detail": "alert database unavailable"})


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/score")
def score(batch: Batch):
    rows = [{**p.model_dump(), "src_ip": str(p.src_ip), "dst_ip": str(p.dst_ip)} for p in batch.packets]
    flows = extract_flow_features(pd.DataFrame(rows, columns=PACKET_COLUMNS))
    results = state["detector"].detect_zero_day_anomaly(flows)
    alerts = state["logger"].log_threat_and_mitigate(results)
    columns = ["window_start", "src_ip", "dst_ip", "dst_port", "protocol", "verdict",
               "attack_type", "attack_probability", "anomaly_score"]
    return {"flows": results[columns].to_dict(orient="records"), "new_alerts": alerts}


@app.get("/alerts")
def alerts(limit: int = 50):
    return state["logger"].recent(max(1, min(limit, 500)))
