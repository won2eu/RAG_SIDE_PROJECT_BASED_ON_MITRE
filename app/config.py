import os
from functools import lru_cache
from dotenv import load_dotenv


class Settings:
    openai_api_key: str | None
    mitre_json_path: str | None
    chroma_dir: str
    simulate_interval_seconds: int

    def __init__(self) -> None:
        self.openai_api_key = os.getenv("OPENAI_API_KEY")
        self.mitre_json_path = os.getenv("MITRE_JSON_PATH")
        self.chroma_dir = os.getenv("CHROMA_DIR", ".chroma")
        self.simulate_interval_seconds = int(os.getenv("SIMULATE_INTERVAL_SECONDS", "60"))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    # .env 자동 로드 (프로젝트 루트 등에서 실행 시 적용)
    load_dotenv()
    return Settings()

