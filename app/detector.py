from __future__ import annotations
import asyncio
from typing import Any, Dict, List

from langchain_openai import ChatOpenAI

'''PromptTemplate : 프롬프트 템플릿 생성'''
try:
    from langchain_core.prompts import PromptTemplate
except ImportError:
    from langchain.prompts import PromptTemplate

from .config import get_settings
from .vectorstore import VectorStoreProvider


_IDENT_PROMPT = PromptTemplate.from_template( #프롬프트 템플릿 생성
#예전에 공부한 프롬프트 엔지니어링에서 role playing을 적용시켜 봄.
    """ 
You are a cyber security analyst specialized in MITRE ATT&CK.
Given the alert text and retrieved context chunks, identify the single most likely MITRE technique.

Return strict JSON with keys: technique_id, name, reasoning.

Alert:
{alert}

Context:
{context}
    """
)
# 위는 실제로 래그가 적용되는 부분이다. 벡터 DB를 활용해서 어떤 MITRE 공격 기법인지 찾아서 JSON으로 알려줌


class Detector:
    def __init__(self) -> None:
        settings = get_settings()
        self._llm = ChatOpenAI(model="gpt-4o-mini", temperature=0, api_key=settings.openai_api_key) #얘가 러너블임

        '''ChromaDB 가져와 검색기로 변환 (검색 옵션 : 상위 4개의 유사한 문서 반환)'''
        self._retriever = VectorStoreProvider.get_store().as_retriever(search_kwargs={"k": 4}) #얘가 러너블임

    #alert_text : 사용자가 입력하는 증상
    async def detect(self, alert_text: str) -> Dict[str, Any]:
        # LangChain 최신 버전에서는 ainvoke 사용
        
        docs = await self._retriever.ainvoke(alert_text) #검색기를 통해 유사한 문서 검색

        context_texts: List[str] = [d.page_content for d in docs] #문서 내용 추출
        context_joined = "\n---\n".join(context_texts) #문서 내용 결합


        prompt = _IDENT_PROMPT.format(alert=alert_text, context=context_joined)

        '''래그 : LLM에게 프롬프트 전달'''
        resp = await self._llm.ainvoke(prompt)
        content = getattr(resp, "content", "{}") #응답을 받아서 content 추출
        
        # JSON 파싱 (마크다운 코드 블록 제거)
        import json
        import re

        # 마크다운 코드 블록에서 JSON 추출
        json_content = content
        if "```" in json_content:
            # ```json ... ``` 또는 ``` ... ``` 패턴에서 JSON 추출
            match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', json_content, re.DOTALL)
            if match:
                json_content = match.group(1)

        # JSON 파싱
        try:
            data = json.loads(json_content)
        except json.JSONDecodeError:
            # JSON 파싱 실패 시 중괄호 사이의 내용만 추출 시도
            match = re.search(r'\{.*\}', json_content, re.DOTALL)
            if match:
                try:
                    data = json.loads(match.group(0))
                except json.JSONDecodeError:
                    data = {"technique_id": None, "name": None, "reasoning": content}
            else:
                data = {"technique_id": None, "name": None, "reasoning": content}

        return {
            "input": alert_text,
            "result": data,
            "context_count": len(docs),
        }


detector = Detector()


