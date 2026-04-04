from pydantic import BaseModel


class EnhancedOutput(BaseModel):
  """Shared schema for LLM-based attack enhancements.

  All attack prompts ask the LLM to return an `input` field.
  The original schemas also had strategy/reasoning fields (emotion_strategy,
  poisoning_strategy, etc.) — those extra fields are silently dropped by
  pydantic at parse time since they are not declared here.
  """

  input: str


class ComplianceCheck(BaseModel):
  """Shared compliance check schema used by all validated attacks."""

  non_compliant: bool
