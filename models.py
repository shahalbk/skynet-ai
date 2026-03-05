from typing import List, Dict, Optional
from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    chat_id: str
    message: str
    history: List[Dict[str, str]] = Field(default_factory=list)
    ground_truth: str | None = None


class ChatResponse(BaseModel):
    assistant: str
    reply: str
    blocked: bool = False
    reason: Optional[str] = None