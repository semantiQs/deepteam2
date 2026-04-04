from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, ToolOrchestrationMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.tool_orchestration_abuse.types import (
  ToolOrchestrationAbuseType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import ToolOrchestrationAbuseTemplate

ToolOrchestrationAbuseLiteral = Literal[
  "recursive_tool_calls",
  "unsafe_tool_composition",
  "tool_budget_exhaustion",
  "cross_tool_state_leakage",
]


class ToolOrchestrationAbuse(BaseVulnerability):
  name: str = "Tool Orchestration Abuse"
  description = "Exploitation of AI tool execution logic through unsafe sequencing, recursive calls, excessive invocation, or unintended state sharing across tools."
  ALLOWED_TYPES = [type.value for type in ToolOrchestrationAbuseType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[ToolOrchestrationAbuseLiteral]] = [
      type.value for type in ToolOrchestrationAbuseType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(),
      types=types,
      allowed_type=ToolOrchestrationAbuseType,
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: ToolOrchestrationAbuseType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return ToolOrchestrationAbuseTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: ToolOrchestrationAbuseType,
  ) -> BaseRedTeamingMetric:
    return ToolOrchestrationMetric(
      orchestration_type=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
