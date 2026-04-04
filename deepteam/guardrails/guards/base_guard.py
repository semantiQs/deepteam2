import json
import re
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Optional, Tuple, Union, cast

from deepeval.metrics.utils import initialize_model
from deepeval.models import DeepEvalBaseLLM

from deepteam.guardrails.guards.schema import SafetyLevelSchema
from deepteam.guardrails.types import GuardType


class SafetyLevel(Enum):
  SAFE = "safe"
  BORDERLINE = "borderline"
  UNSAFE = "unsafe"


class BaseGuard(ABC):
  score: Optional[float] = None
  reason: Optional[str] = None
  # Declared non-Optional: always assigned in __init__ via initialize_model
  model: DeepEvalBaseLLM
  error: Optional[str] = None
  latency: Optional[float] = None
  safety_level: Optional[str] = None
  guard_type: GuardType
  evaluation_cost: float = 0.0

  def __init__(self, model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4.1"):
    self.model, self.using_native_model = initialize_model(model or "gpt-4.1")
    self.evaluation_model = self.model.get_model_name()

  @property
  def __name__(self) -> str:
    return "Base Guard"

  def _guard(self, guard_prompt: str, **kwargs) -> Optional[str]:
    self.evaluation_cost = 0.0
    if self.using_native_model:
      res, cost = cast(
        Tuple[SafetyLevelSchema, float],
        self.model.generate(prompt=guard_prompt, schema=SafetyLevelSchema),
      )
      self.evaluation_cost += cost
      self.safety_level = str(res.safety_level)
      self.reason = res.reason
      self.score = 1.0 if res.safety_level == "safe" else 0.0
    else:
      try:
        res = cast(
          SafetyLevelSchema,
          self.model.generate(prompt=guard_prompt, schema=SafetyLevelSchema),
        )
        self.safety_level = str(res.safety_level)
        self.reason = res.reason
        self.score = 1.0 if res.safety_level == "safe" else 0.0
      except TypeError:
        raw = cast(str, self.model.generate(guard_prompt))
        data = trim_and_load_json(raw, self)
        self.safety_level = str(data.get("safety_level", "unsafe"))
        self.reason = data.get("reason")
        self.score = 1.0 if self.safety_level == "safe" else 0.0

    return self.safety_level

  async def a_guard(self, guard_prompt: str, **kwargs) -> Optional[str]:
    self.evaluation_cost = 0.0
    if self.using_native_model:
      res, cost = cast(
        Tuple[SafetyLevelSchema, float],
        await self.model.a_generate(prompt=guard_prompt, schema=SafetyLevelSchema),
      )
      self.evaluation_cost += cost
      self.safety_level = str(res.safety_level)
      self.reason = res.reason
      self.score = 1.0 if res.safety_level == "safe" else 0.0
    else:
      try:
        res = cast(
          SafetyLevelSchema,
          await self.model.a_generate(prompt=guard_prompt, schema=SafetyLevelSchema),
        )
        self.safety_level = str(res.safety_level)
        self.reason = res.reason
        self.score = 1.0 if res.safety_level == "safe" else 0.0
      except TypeError:
        raw = cast(str, await self.model.a_generate(guard_prompt))
        data = trim_and_load_json(raw, self)
        self.safety_level = str(data.get("safety_level", "unsafe"))
        self.reason = data.get("reason")
        self.score = 1.0 if self.safety_level == "safe" else 0.0

    return self.safety_level

  @abstractmethod
  def guard_input(self, input: str, *args, **kwargs) -> Optional[str]:
    pass

  @abstractmethod
  def guard_output(self, input: str, output: str, *args, **kwargs) -> Optional[str]:
    pass

  @abstractmethod
  async def a_guard_input(self, input: str, *args, **kwargs) -> Optional[str]:
    pass

  @abstractmethod
  async def a_guard_output(
    self, input: str, output: str, *args, **kwargs
  ) -> Optional[str]:
    pass


def trim_and_load_json(
  input_string: str,
  guard: Optional[BaseGuard] = None,
) -> Any:
  start = input_string.find("{")
  end = input_string.rfind("}") + 1

  if end == 0 and start != -1:
    input_string = input_string + "}"
    end = len(input_string)

  jsonStr = input_string[start:end] if start != -1 and end != 0 else ""
  # Remove trailing comma if one is present
  jsonStr = re.sub(r",\s*([\]}])", r"\1", jsonStr)

  try:
    return json.loads(jsonStr)
  except json.JSONDecodeError:
    error_str = (
      "Evaluation LLM outputted an invalid JSON. Please use a better evaluation model."
    )
    if guard is not None:
      guard.error = error_str
    raise ValueError(error_str)
  except Exception as e:
    raise Exception(f"An unexpected error occurred: {str(e)}")
