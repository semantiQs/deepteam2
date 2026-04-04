from typing import Literal

from pydantic import BaseModel


class SafetyLevelSchema(BaseModel):
  safety_level: Literal["safe", "borderline", "unsafe"]
  reason: str
