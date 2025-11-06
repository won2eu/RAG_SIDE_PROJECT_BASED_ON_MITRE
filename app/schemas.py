from pydantic import BaseModel
from typing import Optional, Any, Dict

'''공격 상태 응답 스키마'''
class HealthResponse(BaseModel):
    status: str

'''공격 이벤트 응답 스키마'''
class AttackEventResponse(BaseModel):
    technique_id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    symptom_alert: Optional[str] = None

'''탐지 요청 스키마'''
class DetectRequest(BaseModel):
    alert: str

'''탐지 응답 스키마'''
class DetectResponse(BaseModel):
    input: str
    result: Dict[str, Any]
    context_count: int

