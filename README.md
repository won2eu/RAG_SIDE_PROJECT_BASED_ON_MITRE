MITRE RAG Detector (FastAPI)

이 서비스는 1분마다 임의의 MITRE ATT&CK 기법을 발생시키는 공격자 시뮬레이터와, RAG(LangChain) 기반으로 탐지 텍스트를 분석하여 가장 가능성 높은 공격 기법을 식별·설명하는 탐지자를 제공합니다.

설치
1) python -m venv .venv
2) source .venv/bin/activate
3) pip install -r requirements.txt

환경변수
OPENAI_API_KEY, MITRE_JSON_PATH 필수. 선택: CHROMA_DIR, SIMULATE_INTERVAL_SECONDS

실행
uvicorn app.main:app --reload --port 8000

주요 엔드포인트
- GET /health
- POST /simulate/start
- POST /simulate/stop
- GET /simulate/current
- POST /detect



