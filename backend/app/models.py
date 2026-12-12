import base64
from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, Field, model_validator, ConfigDict

class ContactSignals(BaseModel):
    style_deviation: float = Field(default=0, ge=0, le=1)
    unusual_hour: bool = False
    account_name_mismatch: bool = False
    refuses_call: bool = False

class QuestionOption(BaseModel):
    id: str
    label: str
    risk_delta: int
    sets: list[str] = Field(default_factory=list)

class Question(BaseModel):
    id: str
    text: str
    why: str
    options: list[QuestionOption] = Field(min_length=2, max_length=3)

class Answer(BaseModel):
    question_id: str
    option_id: str
    risk_delta: int
    sets: list[str] = Field(default_factory=list)

class AnalyzeRequest(BaseModel):
    event_id: UUID
    source: Literal["sms", "zalo", "messenger", "shared_image", "shared_text"]
    sender: str = Field(max_length=256)
    sender_type: Literal["phone", "brandname", "display_name", "unknown"]
    sender_in_contacts: bool = False
    text_masked: str = Field(default="", max_length=100000)
    image_base64: str | None = None
    contact_signals: ContactSignals = Field(default_factory=ContactSignals)
    received_at: datetime
    answers: list[Answer] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def validate_image(self):
        if self.image_base64 is not None:
            if self.source != "shared_image":
                raise ValueError("image requires shared_image")
            if len(self.image_base64) > 5592408:
                raise ValueError("image too large")
            try:
                decoded = base64.b64decode(self.image_base64, validate=True)
            except Exception:
                raise ValueError("invalid base64") from None
            if len(decoded) > 4 * 1024 * 1024:
                raise ValueError("image too large")
        return self

class Evidence(BaseModel):
    type: Literal["url", "phone", "account"]
    value: str
    finding: str

class Source(BaseModel):
    title: str
    url: str

class Verdict(BaseModel):
    event_id: UUID
    level: Literal["RED", "YELLOW", "GREEN"]
    score: int = Field(ge=0, le=100)
    scenario_id: str | None = None
    scenario_vi: str | None = None
    hacked_contact_suspected: bool = False
    reasons: list[str] = Field(default_factory=list, max_length=3)
    next_steps_predicted: list[str] = Field(default_factory=list, max_length=2)
    advice: list[str] = Field(default_factory=list, max_length=3)
    evidence: list[Evidence] = Field(default_factory=list)
    sources: list[Source] = Field(default_factory=list)
    unavailable_checks: list[str] = Field(default_factory=list)
    analyzed_by: Literal["rules", "rules+ml", "rules+llm", "rules+ml+llm"] = "rules"
    ml_probability: float | None = None
    questions: list[Question] = Field(default_factory=list, max_length=3)
    answered: int = 0

class Indicator(BaseModel):
    type: Literal["phone", "url", "account"]
    value: str = Field(min_length=1, max_length=2048)

class ReportRequest(BaseModel):
    indicators: list[Indicator] = Field(max_length=100)
    scenario_id: str

class LLMResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scenario_id: str | None
    scenario_llm_score: int = Field(ge=0, le=100)
    asks_money: bool
    asks_otp_password: bool
    impersonates_authority: bool
    hacked_contact_suspected: bool
    reasons: list[str] = Field(max_length=3)
    next_steps_predicted: list[str] = Field(max_length=2)
    # Validate untrusted suggestions separately so a bad question cannot discard the verdict.
    questions: list[dict] | None = None
