from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass
from typing import Optional

from langchain_openai import ChatOpenAI
try:
    from langchain_core.prompts import PromptTemplate
except ImportError:
    from langchain.prompts import PromptTemplate

from .config import get_settings
from .vectorstore import VectorStoreProvider, Technique


_SYMPTOM_PROMPT = PromptTemplate.from_template(
    """
Generate a short security alert symptom (1-2 sentences max) for this MITRE attack technique.
The alert should be in English and describe what a security system would detect.

Technique: {name} (ID: {technique_id})
Description: {description}

Return ONLY the alert text, no explanation or additional text.
    """
)


@dataclass
class AttackEvent:
    technique_id: str #공격 ID
    name: str #공격 이름
    description: str #공격 설명
    symptom_alert: Optional[str] = None #공격 증상


class AttackSimulator:
    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._current: Optional[AttackEvent] = None
        self._llm: Optional[ChatOpenAI] = None

    @property
    def current(self) -> Optional[AttackEvent]:
        return self._current

    def _get_llm(self) -> ChatOpenAI:
        if self._llm is None:
            settings = get_settings()
            self._llm = ChatOpenAI(model="gpt-4o-mini", temperature=0.3, api_key=settings.openai_api_key)
        return self._llm

    async def _generate_symptom(self, technique: Technique) -> str:
        """LLM으로 짧은 증상 alert 생성"""
        try:
            prompt = _SYMPTOM_PROMPT.format(
                name=technique.name,
                technique_id=technique.technique_id,
                description=technique.description[:500]  # 너무 길지 않게 제한
            )
            llm = self._get_llm()
            resp = await llm.ainvoke(prompt)
            symptom = getattr(resp, "content", "").strip()
            # 200자 이내로 제한
            if len(symptom) > 200:
                symptom = symptom[:197] + "..."
            return symptom
        except Exception:
            return f"Suspicious activity detected: {technique.name} technique identified."

    async def _loop(self) -> None:
        settings = get_settings()
        while not self._stop_event.is_set():
            techniques = VectorStoreProvider.get_all_techniques()
            if techniques:
                picked: Technique = random.choice(techniques)
                symptom = await self._generate_symptom(picked)
                self._current = AttackEvent(
                    technique_id=picked.technique_id,
                    name=picked.name,
                    description=picked.description,
                    symptom_alert=symptom,
                )
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=settings.simulate_interval_seconds)
            except asyncio.TimeoutError:
                continue

    def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._stop_event.set()
            try:
                await asyncio.wait_for(self._task, timeout=5)
            except asyncio.TimeoutError:
                self._task.cancel()
        self._task = None


# 싱글톤 인스턴스
simulator = AttackSimulator()



