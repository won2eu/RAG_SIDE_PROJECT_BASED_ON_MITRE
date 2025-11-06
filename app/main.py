from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI

from .config import get_settings
from .vectorstore import VectorStoreProvider
from .attack_simulator import simulator
from .detector import detector
from .schemas import HealthResponse, AttackEventResponse, DetectRequest, DetectResponse


@asynccontextmanager
async def lifespan(app: FastAPI):
    # RAG/VectorStore 초기화 및 시뮬레이터 시작
    VectorStoreProvider.ensure_initialized()
    simulator.start()
    try:
        yield
    finally:
        await simulator.stop()


app = FastAPI(title="MITRE RAG Detector", lifespan=lifespan)


@app.post("/simulate/start", response_model=HealthResponse)
async def simulate_start():
    simulator.start()
    return HealthResponse(status="started")


@app.post("/simulate/stop", response_model=HealthResponse)
async def simulate_stop():
    await simulator.stop()
    return HealthResponse(status="stopped")


@app.get("/simulate/current", response_model=AttackEventResponse)
async def simulate_current():
    cur = simulator.current
    if not cur:
        return AttackEventResponse()
    return AttackEventResponse(
        technique_id=cur.technique_id,
        name=cur.name,
        description=cur.description,
        symptom_alert=cur.symptom_alert
    )


@app.post("/detect", response_model=DetectResponse)
async def detect(req: DetectRequest):
    result = await detector.detect(req.alert)
    return DetectResponse(**result)

