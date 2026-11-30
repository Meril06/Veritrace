"""Standard record of one analyzer run on one evidence item.

Every analyzer execution is written in this shape, validated before it is stored, so the
tool outputs shown to a user are real execution records and not a summary written afterwards.
"""
from typing import Literal

from pydantic import BaseModel, Field

VERSIONS = {
    "email_analyzer": "1.1", "log_analyzer": "1.1", "file_analyzer": "1.1", "url_analyzer": "1.1",
    "ioc_analyzer": "1.1", "signin_analyzer": "1.0", "text_extractor": "1.0", "safety_screen": "1.0", "integrity_check": "1.0",
}


class AnalysisRunRecord(BaseModel):
    analysis_id: str = Field(pattern=r"^AN-\d{3,}$")
    evidence_id: str = Field(pattern=r"^EV-\d{3,}$")
    analyzer: Literal["email_analyzer", "log_analyzer", "file_analyzer", "url_analyzer", "ioc_analyzer", "signin_analyzer",
                      "text_extractor", "safety_screen", "integrity_check"]
    analyzer_version: str
    status: Literal["completed", "completed_with_fallback", "failed", "skipped"]
    observations: int = Field(ge=0)
    indicators: list[str] = []
    findings: list[str] = []
    warnings: list[str] = []
    errors: list[str] = []
    timestamp: str
