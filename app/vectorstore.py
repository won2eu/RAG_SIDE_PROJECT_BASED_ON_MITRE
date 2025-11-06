from __future__ import annotations #타입 힌트
from .config import get_settings
import json #JSON 파싱
import os
from dataclasses import dataclass #데이터 클래스
from pathlib import Path #경로 라이브러리
from typing import Any, Dict, List #타입 힌트
from langchain_core.documents import Document #문서 클래스 제공

# 복잡한 metadata 필터링용
from langchain_community.vectorstores.utils import filter_complex_metadata

'''임베딩 모델 : 텍스트를 벡터 형태로 변환'''
from langchain_openai import OpenAIEmbeddings

'''텍스트 분할기 : 문서를 청크(작은 조각)로 분할'''
from langchain_text_splitters import RecursiveCharacterTextSplitter

'''문서 로더 : JSON 파일을 Document로 변환'''
try:
    from langchain_community.document_loaders import JSONLoader
except ImportError:
    JSONLoader = None  # langchain-community가 없으면 None

'''
벡터 DB Chroma import
이번 실습에서는 Chroma를 사용함.
'''
try:
    from langchain_chroma import Chroma
except ImportError:
    from langchain.vectorstores import Chroma


#데이터 클래스 : enterprise-attack.json에서 추출 할 필드들
@dataclass 
class Technique:
    technique_id: str
    name: str
    description: str
    tactics: List[str]
    references: List[str]


class VectorStoreProvider:
    """벡터 스토어 제공자 - 싱글톤 패턴"""
    _store: Any = None
    _techniques: List[Technique] = []
    _initialized: bool = False

    @classmethod
    def ensure_initialized(cls) -> None:
        """벡터 스토어 초기화 (한 번만 실행)"""
        if cls._initialized:
            return
        
        settings = get_settings()
        
        # JSON 파일 경로
        json_path = settings.mitre_json_path or "enterprise-attack.json"
                
        # jq_schema로 attack-pattern 타입만 필터링하고 필요한 필드 추출
        jq_schema = '.objects[] | select(.type == "attack-pattern") | {technique_id: (.external_references[]? | select(.source_name == "mitre-attack") | .external_id), name, description, kill_chain_phases, external_references}'
        
        ''' JSONLoader : JSON 파일을 Document로 변환 '''
        loader = JSONLoader(
            file_path=json_path,
            jq_schema=jq_schema,
            text_content=False
        )
        
        # 문서 로드
        all_docs = loader.load()
        docs_to_store = all_docs[:300]  # 처음 300개만 사용
        
        # Technique 및 document 객체를 담을 리스트
        # Technique : 공격 기법 정보를 담은 클래스 (attack_simulator.py에서 쓸거임)
        # Document : 검색용 텍스트와 메타데이터를 담은 클래스 (벡터 DB에서 쓸거임)

        techniques: List[Technique] = []
        documents: List[Document] = []
        
        for doc in docs_to_store:
            # JSONLoader는 text_content=False일 때 page_content에 JSON 문자열을 저장
            
            # page_content는 JSON 문자열이므로 파싱
            try:
                data = json.loads(doc.page_content) # JSON 문자열을 딕셔너리로 변환
            except json.JSONDecodeError:
                continue
            
            if not isinstance(data, dict):
                continue
            
            # technique_id 추출
            technique_id = data.get("technique_id") or data.get("external_id")
            if not technique_id:
                continue
            
            # name, description 추출
            name = data.get("name", "")
            description = data.get("description", "")
            
            # tactics 추출 (kill_chain_phases에서 phase_name) :공격 전술?
            tactics = []
            kill_chain_phases = data.get("kill_chain_phases", [])
            if isinstance(kill_chain_phases, list):
                for phase in kill_chain_phases:
                    if isinstance(phase, dict) and "phase_name" in phase:
                        tactics.append(phase["phase_name"])
            
            # references 추출 (external_references에서 url)
            references = []
            external_refs = data.get("external_references", [])
            if isinstance(external_refs, list):
                for ref in external_refs:
                    if isinstance(ref, dict) and "url" in ref:
                        references.append(ref["url"])
            
            # Technique 객체 생성
            technique = Technique(
                technique_id=technique_id,
                name=name,
                description=description,
                tactics=tactics,
                references=references
            )
            techniques.append(technique)
            
            # Document 생성 (검색용 텍스트)
            search_text = f"Technique ID: {technique_id}\nName: {name}\nDescription: {description}\nTactics: {', '.join(tactics)}"
            
            # 빈 텍스트 체크
            if not search_text.strip():
                continue
            
            document = Document(
                page_content=search_text,
                metadata={
                    "technique_id": technique_id,
                    "name": name,
                    "tactics": tactics,
                    "references": references[:5]  # 처음 5개만 메타데이터에 저장
                }
            )
            documents.append(document)
        
        if not documents:
            raise ValueError("로드된 문서가 없습니다.")
        
        cls._techniques = techniques
        
        # 임베딩 모델 OpenAI Embeddings 사용!!
        embeddings = OpenAIEmbeddings(api_key=settings.openai_api_key)
        
        # 텍스트 분할기 청킹 사이즈가 너무 크면 관련성 떨어짐, 청킹 사이즈가 너무 작으면 문맥 손실 발생
        text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=1000,
            chunk_overlap=200 # 정보 잘림 방지 -> 검색 품질 향상!
        )
        
        # 문서 분할 : 텍스트 분할기를 사용하여 문서를 청크로 분할
        split_docs = text_splitter.split_documents(documents)
        
        # 빈 문서 필터링 : 빈 문서 제거
        split_docs = [doc for doc in split_docs if doc.page_content and doc.page_content.strip()]
        
        if not split_docs:
            raise ValueError("분할 후 유효한 문서가 없습니다.")
        
        # ChromaDB는 리스트 타입 metadata를 허용하지 않으므로 필터링
        # list를 문자열로 바꾸어줌
        split_docs = filter_complex_metadata(split_docs)
        
        # Chroma 벡터 스토어 생성/로드 : 문서를 벡터 데이터베이스에 저장
        cls._store = Chroma.from_documents(
            documents=split_docs,
            embedding=embeddings,
            persist_directory=settings.chroma_dir
        )
        
        cls._initialized = True

    @classmethod
    def get_store(cls) -> Any:
        """벡터 스토어 반환"""
        if not cls._initialized:
            cls.ensure_initialized()
        return cls._store

    @classmethod
    def get_all_techniques(cls) -> List[Technique]:
        """모든 공격 기법 반환"""
        if not cls._initialized:
            cls.ensure_initialized()
        return cls._techniques
